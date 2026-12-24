package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
	"google.golang.org/protobuf/types/known/timestamppb"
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

type storedSourceEntry struct {
	AssertionID       int64          `json:"assertion_id"`
	SourceConnector   string         `json:"source_connector"`
	SourcePriority    int            `json:"source_priority"`
	Subtype           string         `json:"subtype"`
	FreshnessPolicy   string         `json:"freshness_policy"`
	TTLSeconds        int            `json:"ttl_seconds"`
	StaleAfterEpochMS int64          `json:"stale_after_epoch_ms"`
	Attributes        map[string]any `json:"attributes"`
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

func resolveAliasURITx(ctx context.Context, tx pgx.Tx, tenantID, uri string) string {
	uri = strings.TrimSpace(uri)
	if tenantID == "" || uri == "" {
		return uri
	}
	var canonical string
	if err := tx.QueryRow(ctx, `
		SELECT canonical_sid_uri
		  FROM public.graph_entity_aliases
		 WHERE tenant_id = $1::UUID AND alias_uri = $2
	`, tenantID, uri).Scan(&canonical); err == nil && canonical != "" {
		return canonical
	}
	return uri
}

func decodeStoredActiveSources(raw []byte) map[string]storedSourceEntry {
	out := make(map[string]storedSourceEntry)
	if len(raw) == 0 {
		return out
	}
	if err := json.Unmarshal(raw, &out); err == nil && len(out) > 0 {
		hasStruct := false
		for _, v := range out {
			if v.SourcePriority > 0 || len(v.Attributes) > 0 {
				hasStruct = true
				break
			}
		}
		if hasStruct {
			return out
		}
	}
	// Legacy `{ "connector": 90 }` compatibility fallback
	var legacy map[string]int
	if json.Unmarshal(raw, &legacy) == nil {
		for k, prio := range legacy {
			out[k] = storedSourceEntry{
				SourceConnector: k,
				SourcePriority:  prio,
			}
		}
	}
	return out
}

// UpsertEntityAliases persists SID URI aliases in `graph_entity_aliases` under `FORCE ROW LEVEL SECURITY`.
func (s *Store) UpsertEntityAliases(ctx context.Context, sess SessionContext, tenantID string, aliases []*v1.EntityAlias) (int32, error) {
	var count int32
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		for _, al := range aliases {
			if al == nil || strings.TrimSpace(al.AliasUri) == "" || strings.TrimSpace(al.CanonicalSidUri) == "" {
				continue
			}
			src := firstNonEmptyStr(al.SourceConnector, "manual")
			if _, err := tx.Exec(ctx, `
				INSERT INTO public.graph_entity_aliases (tenant_id, alias_uri, canonical_sid_uri, source_connector, updated_at)
				VALUES ($1::UUID, $2, $3, $4, now())
				ON CONFLICT (tenant_id, alias_uri) DO UPDATE
				   SET canonical_sid_uri = EXCLUDED.canonical_sid_uri,
				       source_connector = EXCLUDED.source_connector,
				       updated_at = now()
			`, tenantID, strings.TrimSpace(al.AliasUri), strings.TrimSpace(al.CanonicalSidUri), src); err != nil {
				return err
			}
			count++
		}
		return nil
	})
	return count, err
}

func (s *Store) ListEntityAliases(ctx context.Context, sess SessionContext, tenantID, canonicalFilter string) ([]*v1.EntityAlias, error) {
	var out []*v1.EntityAlias
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT alias_uri, canonical_sid_uri, source_connector, updated_at
			  FROM public.graph_entity_aliases
			 WHERE tenant_id = $1::UUID
			   AND ($2 = '' OR canonical_sid_uri = $2)
			 ORDER BY alias_uri ASC
		`, tenantID, strings.TrimSpace(canonicalFilter))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var al v1.EntityAlias
			var updatedAt time.Time
			if err := rows.Scan(&al.AliasUri, &al.CanonicalSidUri, &al.SourceConnector, &updatedAt); err != nil {
				return err
			}
			al.UpdatedAt = timestamppb.New(updatedAt)
			out = append(out, &al)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteEntityAlias(ctx context.Context, sess SessionContext, tenantID, aliasURI string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.graph_entity_aliases WHERE tenant_id = $1::UUID AND alias_uri = $2`, tenantID, strings.TrimSpace(aliasURI))
		return err
	})
}

func (s *Store) ListNodeAssertions(ctx context.Context, sess SessionContext, tenantID, subjectURI string) ([]*v1.AssertionProvenanceRecord, error) {
	var out []*v1.AssertionProvenanceRecord
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		resolved := resolveAliasURITx(ctx, tx, tenantID, subjectURI)
		rows, err := tx.Query(ctx, `
			SELECT assertion_id, assertion_kind, source_connector, source_priority,
			       freshness_policy, ttl_seconds, attributes::TEXT, valid_from, valid_to, recorded_at
			  FROM public.graph_assertions
			 WHERE tenant_id = $1::UUID AND subject_uri = $2
			 ORDER BY assertion_id DESC
			 LIMIT 100
		`, tenantID, resolved)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var rec v1.AssertionProvenanceRecord
			var kindStr, freshStr string
			var validFrom, recordedAt time.Time
			var validTo *time.Time
			if err := rows.Scan(
				&rec.AssertionId, &kindStr, &rec.SourceConnector, &rec.SourcePriority,
				&freshStr, &rec.TtlSeconds, &rec.AttributesJson, &validFrom, &validTo, &recordedAt,
			); err != nil {
				return err
			}
			switch kindStr {
			case "node_retire":
				rec.AssertionKind = v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE
			case "edge_upsert":
				rec.AssertionKind = v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT
			case "edge_retire":
				rec.AssertionKind = v1.AssertionKind_ASSERTION_KIND_EDGE_RETIRE
			default:
				rec.AssertionKind = v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT
			}
			if freshStr == "human_attested" {
				rec.FreshnessPolicy = v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED
			} else {
				rec.FreshnessPolicy = v1.FreshnessPolicy_FRESHNESS_POLICY_CONNECTOR_HEARTBEAT_TTL
			}
			rec.ValidFrom = timestamppb.New(validFrom)
			if validTo != nil {
				rec.ValidTo = timestamppb.New(*validTo)
			}
			rec.RecordedAt = timestamppb.New(recordedAt)
			out = append(out, &rec)
		}
		return rows.Err()
	})
	return out, err
}

func validateGraphAssertion(a graph.Assertion) error {
	if !isValidUUIDStr(a.TenantID) {
		return fmt.Errorf("invalid tenant_id %q", a.TenantID)
	}
	switch a.Kind {
	case "node_upsert", "node_retire":
		if strings.TrimSpace(a.SubjectLayer) == "" || strings.TrimSpace(a.SubjectURI) == "" {
			return fmt.Errorf("%s requires non-empty subject_layer and subject_uri", a.Kind)
		}
	case "edge_upsert", "edge_retire":
		if strings.TrimSpace(a.SubjectLayer) == "" || strings.TrimSpace(a.SubjectURI) == "" ||
			strings.TrimSpace(a.Predicate) == "" || strings.TrimSpace(a.ObjectLayer) == "" || strings.TrimSpace(a.ObjectURI) == "" {
			return fmt.Errorf("%s requires non-empty subject_layer, subject_uri, predicate, object_layer, and object_uri", a.Kind)
		}
	default:
		return fmt.Errorf("unsupported assertion kind %q", a.Kind)
	}
	return nil
}

func isValidUUIDStr(s string) bool {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) != 36 {
		return false
	}
	for i, c := range trimmed {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func lockGraphSnapshotKeyTx(ctx context.Context, tx pgx.Tx, tenantID, keySHA string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('graph_snapshot:' || $1::TEXT || ':' || $2, 0))`, tenantID, keySHA)
	if err != nil {
		return fmt.Errorf("lock graph_snapshot key: %w", err)
	}
	return nil
}

// UpsertGraphAssertion persists a SID topology assertion into `graph_assertions`
// (triggering `trg_enforce_cross_tenant_graph_edge` in PostgreSQL!), acquires a per-entity
// transaction-scoped advisory lock (`B10`) before `SELECT ... FOR UPDATE` multi-connector
// `SourcePriority` compaction into `graph_snapshots`, maintains temporal `resource_presence_intervals`
// (`B24`), and emits the **compacted merged assertion** to `wal_relay_events`
// (`openmsp.<tenant_id>.graph_assertions`) so Neo4j `TEMPLATE A1/A2` never clobbers higher-priority
// attributes (**Hardening-Q4**)!
func (s *Store) UpsertGraphAssertion(ctx context.Context, sess SessionContext, a graph.Assertion) error {
	if sess.ScopeMode == "platform_admin" || sess.ScopeMode == "system_projector" {
		a.CallerIsMSP = true
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return UpsertGraphAssertionTx(ctx, tx, a)
	})
}

// AssertTopologyBatch validates EVERY assertion up front and commits the entire batch inside
// ONE atomic PostgreSQL transaction (`B16`). If any entry fails validation or SQL constraints,
// zero rows or WAL events are committed. Advisory locks are pre-acquired in deterministic key
// order to eliminate cross-batch deadlocks (`B10`).
func (s *Store) AssertTopologyBatch(ctx context.Context, sess SessionContext, assertions []graph.Assertion) (int, error) {
	if len(assertions) == 0 {
		return 0, nil
	}
	prepared := make([]graph.Assertion, len(assertions))
	for i, a := range assertions {
		if sess.ScopeMode == "platform_admin" || sess.ScopeMode == "system_projector" {
			a.CallerIsMSP = true
		}
		if err := validateGraphAssertion(a); err != nil {
			return 0, fmt.Errorf("topology batch assertion[%d]: %w", i, err)
		}
		prepared[i] = a
	}

	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		type lockTarget struct {
			tenantID string
			keySHA   string
		}
		seen := make(map[string]lockTarget, len(prepared))
		for i := range prepared {
			a := &prepared[i]
			a.SubjectURI = resolveAliasURITx(ctx, tx, a.TenantID, a.SubjectURI)
			objTenant := strings.TrimSpace(a.ObjectTenantID)
			isEdge := strings.HasPrefix(a.Kind, "edge_")
			if isEdge {
				if objTenant == "" {
					objTenant = a.TenantID
				}
				if objTenant == a.TenantID {
					a.ObjectURI = resolveAliasURITx(ctx, tx, objTenant, a.ObjectURI)
				}
				a.ObjectTenantID = objTenant
			}
			keySHA := snapshotKeySHA256(isEdge, a.SubjectURI, a.Predicate, objTenant, a.ObjectURI)
			dedupKey := a.TenantID + "|" + keySHA
			seen[dedupKey] = lockTarget{tenantID: a.TenantID, keySHA: keySHA}
		}
		order := make([]string, 0, len(seen))
		for k := range seen {
			order = append(order, k)
		}
		sort.Strings(order)
		for _, k := range order {
			lt := seen[k]
			if err := lockGraphSnapshotKeyTx(ctx, tx, lt.tenantID, lt.keySHA); err != nil {
				return err
			}
		}
		for i, a := range prepared {
			if err := UpsertGraphAssertionTx(ctx, tx, a); err != nil {
				return fmt.Errorf("topology batch assertion[%d]: %w", i, err)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(prepared), nil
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
	if freshness == "human_attested" && ttl < 86400*30 {
		ttl = 86400 * 90
	}
	subtype := strings.TrimSpace(a.SubjectSubtype)
	if subtype == "" {
		subtype = "GenericEntity"
	}
	sourceConn := firstNonEmptyStr(a.SourceConnector, "manual")

	a.SubjectURI = resolveAliasURITx(ctx, tx, a.TenantID, a.SubjectURI)
	objTenant := strings.TrimSpace(a.ObjectTenantID)
	if strings.HasPrefix(a.Kind, "edge_") {
		if objTenant == "" {
			objTenant = a.TenantID
		}
		if objTenant == a.TenantID {
			a.ObjectURI = resolveAliasURITx(ctx, tx, objTenant, a.ObjectURI)
		}
	}

	isEdge := strings.HasPrefix(a.Kind, "edge_")
	keySHA := snapshotKeySHA256(isEdge, a.SubjectURI, a.Predicate, objTenant, a.ObjectURI)
	staleAfterMS := a.Now.Add(time.Duration(ttl) * time.Second).UnixMilli()

	// Serialize concurrent first-time discoveries and concurrent updates/retires for the
	// exact `(tenant_id, entity_key_sha256)` BEFORE reading `graph_snapshots` (`B10`).
	if err := lockGraphSnapshotKeyTx(ctx, tx, a.TenantID, keySHA); err != nil {
		return err
	}

	var objLayer any
	if strings.TrimSpace(a.ObjectLayer) != "" {
		objLayer = a.ObjectLayer
	}
	sanitizedAttrs := graph.SanitizeAttributes(a.Attributes)
	attrBytes := marshalJSONOrEmpty(sanitizedAttrs)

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
		sourceConn, prio, freshness, ttl, a.Now,
	).Scan(&assertionID)
	if err != nil {
		return fmt.Errorf("insert graph_assertion: %w", err)
	}

	// Lock any existing `graph_snapshots` row for `(tenant_id, entity_key_sha256)` (`FOR UPDATE`)
	var (
		existingMergedRaw  []byte
		existingSourcesRaw []byte
		existingSubtype    string
		existingCosign     bool
		hasExisting        bool
	)
	if qErr := tx.QueryRow(ctx, `
		SELECT subtype, require_client_prod_cosign, merged_state, active_sources
		  FROM public.graph_snapshots
		 WHERE tenant_id = $1::UUID AND entity_key_sha256 = $2
		   FOR UPDATE
	`, a.TenantID, keySHA).Scan(&existingSubtype, &existingCosign, &existingMergedRaw, &existingSourcesRaw); qErr == nil {
		hasExisting = true
	} else if !errors.Is(qErr, pgx.ErrNoRows) {
		return fmt.Errorf("lock graph_snapshot: %w", qErr)
	}

	activeSources := decodeStoredActiveSources(existingSourcesRaw)
	if hasExisting && len(activeSources) > 0 {
		// Backfill legacy single-source attributes if needed
		var prevMerged storedGraphMergedState
		if json.Unmarshal(existingMergedRaw, &prevMerged) == nil {
			for k, entry := range activeSources {
				if len(entry.Attributes) == 0 && len(prevMerged.Attributes) > 0 {
					entry.Attributes = prevMerged.Attributes
					entry.Subtype = firstNonEmptyStr(entry.Subtype, existingSubtype)
					entry.FreshnessPolicy = firstNonEmptyStr(entry.FreshnessPolicy, prevMerged.FreshnessPolicy)
					entry.TTLSeconds = max(3600, prevMerged.TTLSeconds)
					if entry.StaleAfterEpochMS == 0 {
						entry.StaleAfterEpochMS = staleAfterMS
					}
					activeSources[k] = entry
				}
			}
		}
	}

	if strings.HasSuffix(a.Kind, "_retire") {
		delete(activeSources, sourceConn)
	} else {
		activeSources[sourceConn] = storedSourceEntry{
			AssertionID:       assertionID,
			SourceConnector:   sourceConn,
			SourcePriority:    prio,
			Subtype:           subtype,
			FreshnessPolicy:   freshness,
			TTLSeconds:        ttl,
			StaleAfterEpochMS: staleAfterMS,
			Attributes:        sanitizedAttrs,
		}
	}

	compactedAssertion := a
	compactedAssertion.ObjectTenantID = objTenant
	obsUTC := a.Now.UTC()

	if len(activeSources) == 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM public.graph_snapshots WHERE tenant_id = $1::UUID AND entity_key_sha256 = $2`, a.TenantID, keySHA); err != nil {
			return err
		}
		if !isEdge {
			// Close the open temporal presence interval (`B24`) while preserving historical months intact!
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
		if isEdge {
			compactedAssertion.Kind = "edge_retire"
		} else {
			compactedAssertion.Kind = "node_retire"
		}
	} else {
		ordered := make([]storedSourceEntry, 0, len(activeSources))
		for _, entry := range activeSources {
			ordered = append(ordered, entry)
		}
		// Ascending sort by `(SourcePriority, AssertionID)` so higher-priority sources win!
		sort.Slice(ordered, func(i, j int) bool {
			if ordered[i].SourcePriority != ordered[j].SourcePriority {
				return ordered[i].SourcePriority < ordered[j].SourcePriority
			}
			return ordered[i].AssertionID < ordered[j].AssertionID
		})

		mergedAttrs := make(map[string]any)
		mergedFresh := "connector_heartbeat_ttl"
		var maxStaleMS int64
		winningSubtype := subtype
		winningSource := sourceConn
		winningPrio := prio
		for _, src := range ordered {
			for k, v := range src.Attributes {
				mergedAttrs[k] = v
			}
			if src.FreshnessPolicy == "human_attested" {
				mergedFresh = "human_attested"
			}
			if src.StaleAfterEpochMS > maxStaleMS {
				maxStaleMS = src.StaleAfterEpochMS
			}
			if src.Subtype != "" && src.Subtype != "GenericEntity" {
				winningSubtype = src.Subtype
			}
			winningSource = src.SourceConnector
			winningPrio = src.SourcePriority
		}

		effectiveTTL := int((maxStaleMS - a.Now.UnixMilli()) / 1000)
		if effectiveTTL <= 0 {
			effectiveTTL = ttl
		}
		reqCosign := existingCosign
		if rawCosign, hasCosign := a.Attributes["require_client_prod_cosign"].(bool); hasCosign {
			if rawCosign {
				reqCosign = true
			} else if a.CallerIsMSP {
				reqCosign = false
			}
		}
		if reqCosign {
			mergedAttrs["require_client_prod_cosign"] = true
		}

		mergedState := storedGraphMergedState{
			Attributes:       mergedAttrs,
			Predicate:        a.Predicate,
			ObjectTenantID:   objTenant,
			ObjectLayer:      a.ObjectLayer,
			ObjectURI:        a.ObjectURI,
			HighestSource:    winningSource,
			FreshnessPolicy:  mergedFresh,
			TTLSeconds:       effectiveTTL,
			StaleAfterMS:     maxStaleMS,
			LastObservedUnix: a.Now.Unix(),
		}
		mergedBytes, _ := json.Marshal(mergedState)
		sourcesBytes, _ := json.Marshal(activeSources)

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
			// Maintain temporal `resource_presence_intervals` so post-period renames/updates
			// preserve `first_observed_at` and never alter historical billing months (`B24`)!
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

		// Even if a lower-priority source issued `node_retire`, other active sources remain,
		// so emit the compacted `node_upsert`/`edge_upsert` to keep Neo4j 100% consistent!
		if isEdge {
			compactedAssertion.Kind = "edge_upsert"
		} else {
			compactedAssertion.Kind = "node_upsert"
		}
		compactedAssertion.SubjectSubtype = winningSubtype
		compactedAssertion.Attributes = mergedAttrs
		compactedAssertion.SourceConnector = winningSource
		compactedAssertion.SourcePriority = winningPrio
		compactedAssertion.FreshnessPolicy = mergedFresh
		compactedAssertion.TTLSeconds = effectiveTTL
	}

	walPayload, _ := json.Marshal(compactedAssertion)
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

func rowToNodeSnapshot(tenantID, sidURI, layerStr, subtype string, reqCosign bool, mergedRaw, sourcesRaw []byte, updatedAt time.Time, now time.Time) graph.NodeSnapshot {
	var merged storedGraphMergedState
	_ = json.Unmarshal(mergedRaw, &merged)
	if merged.Attributes == nil {
		merged.Attributes = make(map[string]any)
	}
	staleMS := merged.StaleAfterMS
	if staleMS == 0 {
		obs := updatedAt
		if merged.LastObservedUnix > 0 {
			obs = time.Unix(merged.LastObservedUnix, 0).UTC()
		}
		ttl := merged.TTLSeconds
		if ttl <= 0 {
			ttl = 3600
		}
		staleMS = obs.Add(time.Duration(ttl) * time.Second).UnixMilli()
	}
	storedSources := decodeStoredActiveSources(sourcesRaw)
	contrib := make(map[string]graph.SourceContribution, len(storedSources))
	for k, v := range storedSources {
		contrib[k] = graph.SourceContribution{
			AssertionID:       v.AssertionID,
			SourceConnector:   firstNonEmptyStr(v.SourceConnector, k),
			SourcePriority:    v.SourcePriority,
			FreshnessPolicy:   v.FreshnessPolicy,
			StaleAfterEpochMS: v.StaleAfterEpochMS,
			Attributes:        v.Attributes,
		}
	}
	disp := sidURI
	if d, ok := merged.Attributes["display_name"].(string); ok && d != "" {
		disp = d
	}
	env := "production"
	if e, ok := merged.Attributes["environment"].(string); ok && e != "" {
		env = strings.ToLower(e)
	}
	crit := "high"
	if c, ok := merged.Attributes["business_criticality"].(string); ok && c != "" {
		crit = strings.ToLower(c)
	}
	_ = now
	return graph.NodeSnapshot{
		TenantID:                tenantID,
		SidURI:                  sidURI,
		SidLayer:                layerStr,
		Subtype:                 subtype,
		DisplayName:             disp,
		Environment:             env,
		BusinessCriticality:     crit,
		RequireClientProdCosign: reqCosign,
		FreshnessPolicy:         firstNonEmptyStr(merged.FreshnessPolicy, "connector_heartbeat_ttl"),
		StaleAfterEpochMS:       staleMS,
		Active:                  true,
		MergedProperties:        merged.Attributes,
		ActiveSources:           contrib,
		UpdatedAt:               updatedAt,
	}
}

// GetGraphNode performs an O(1) SQL-pushed-down lookup on `idx_graph_snapshots_uri`
// under `FORCE ROW LEVEL SECURITY` for read-your-writes TMF638/639 consistency (**M2-Q5**).
func (s *Store) GetGraphNode(ctx context.Context, sess SessionContext, _ string, tenantID, sidURI string, now time.Time) (graph.NodeSnapshot, bool, error) {
	var out graph.NodeSnapshot
	var found bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		out, found, err = getGraphNodeTx(ctx, tx, tenantID, sidURI, now)
		return err
	})
	return out, found, err
}

func getGraphNodeTx(ctx context.Context, tx pgx.Tx, tenantID, sidURI string, now time.Time) (graph.NodeSnapshot, bool, error) {
	var out graph.NodeSnapshot
	resolved := resolveAliasURITx(ctx, tx, tenantID, sidURI)
	var (
		layerStr, subtype     string
		reqCosign             bool
		mergedRaw, sourcesRaw []byte
		updatedAt             time.Time
	)
	err := tx.QueryRow(ctx, `
			SELECT sid_layer::TEXT, subtype, require_client_prod_cosign, merged_state, active_sources, updated_at
			  FROM public.graph_snapshots
			 WHERE tenant_id = $1::UUID AND is_edge = false AND sid_uri = $2
		`, tenantID, resolved).Scan(&layerStr, &subtype, &reqCosign, &mergedRaw, &sourcesRaw, &updatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return out, false, nil
		}
		return out, false, err
	}
	out = rowToNodeSnapshot(tenantID, resolved, layerStr, subtype, reqCosign, mergedRaw, sourcesRaw, updatedAt, now)
	return out, true, nil
}

// ListGraphNodes pushes `tenant_id`, `sid_layer`, and `subtype` predicates directly down into PostgreSQL.
func (s *Store) ListGraphNodes(ctx context.Context, sess SessionContext, _ string, tenantID, layerFilter, subtypeFilter string, now time.Time) ([]graph.NodeSnapshot, error) {
	var out []graph.NodeSnapshot
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT sid_uri, sid_layer::TEXT, subtype, require_client_prod_cosign, merged_state, active_sources, updated_at
			  FROM public.graph_snapshots
			 WHERE tenant_id = $1::UUID
			   AND is_edge = false
			   AND ($2 = '' OR sid_layer::TEXT = $2)
			   AND ($3 = '' OR subtype = $3)
			 ORDER BY sid_uri ASC
		`, tenantID, strings.TrimSpace(layerFilter), strings.TrimSpace(subtypeFilter))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				sidURI, layerStr, subtype string
				reqCosign                 bool
				mergedRaw, sourcesRaw     []byte
				updatedAt                 time.Time
			)
			if err := rows.Scan(&sidURI, &layerStr, &subtype, &reqCosign, &mergedRaw, &sourcesRaw, &updatedAt); err != nil {
				return err
			}
			out = append(out, rowToNodeSnapshot(tenantID, sidURI, layerStr, subtype, reqCosign, mergedRaw, sourcesRaw, updatedAt, now))
		}
		return rows.Err()
	})
	return out, err
}

// LoadAllCompactedGraphAssertions loads every compacted node and edge from `public.graph_snapshots`
// (nodes first, edges second) under `system_projector` scope so `Neo4jProjector` can cold-seed
// or DR-recover any Neo4j pod without waiting on historic JetStream retention (**Hardening-Q4**).
func (s *Store) LoadAllCompactedGraphAssertions(ctx context.Context) ([]graph.Assertion, error) {
	var out []graph.Assertion
	now := time.Now().UTC()
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT tenant_id::TEXT, sid_uri, is_edge, sid_layer::TEXT, subtype, require_client_prod_cosign, merged_state
			  FROM public.graph_snapshots
			 ORDER BY is_edge ASC, updated_at ASC
		`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				tenantID, sidURI, layerStr, subtype string
				isEdge, reqCosign                   bool
				mergedRaw                           []byte
			)
			if err := rows.Scan(&tenantID, &sidURI, &isEdge, &layerStr, &subtype, &reqCosign, &mergedRaw); err != nil {
				return err
			}
			var merged storedGraphMergedState
			_ = json.Unmarshal(mergedRaw, &merged)
			if reqCosign {
				if merged.Attributes == nil {
					merged.Attributes = make(map[string]any)
				}
				merged.Attributes["require_client_prod_cosign"] = true
			}
			obsAt := now
			if merged.LastObservedUnix > 0 {
				obsAt = time.Unix(merged.LastObservedUnix, 0).UTC()
			}
			kind := "node_upsert"
			if isEdge {
				kind = "edge_upsert"
			}
			out = append(out, graph.Assertion{
				TenantID:        tenantID,
				Kind:            kind,
				SubjectLayer:    layerStr,
				SubjectURI:      sidURI,
				SubjectSubtype:  subtype,
				Predicate:       merged.Predicate,
				ObjectTenantID:  firstNonEmptyStr(merged.ObjectTenantID, tenantID),
				ObjectLayer:     merged.ObjectLayer,
				ObjectURI:       merged.ObjectURI,
				Attributes:      merged.Attributes,
				SourceConnector: firstNonEmptyStr(merged.HighestSource, "postgres-snapshot"),
				SourcePriority:  100,
				FreshnessPolicy: firstNonEmptyStr(merged.FreshnessPolicy, "connector_heartbeat_ttl"),
				TTLSeconds:      max(60, merged.TTLSeconds),
				CallerIsMSP:     true,
				Now:             obsAt,
			})
		}
		return rows.Err()
	})
	return out, err
}

// ComputeFallbackBlastRadius computes blast radius from PostgreSQL `graph_snapshots` when all
// Neo4j pods are unreachable/lagging, preserving anonymized cross-tenant shared-infra counts
// while NEVER leaking unauthorized `SidURI`s and forcing `HasStaleTopologyHop = true` (**M2-Q5**).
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
	eng, _, err := s.hydrateAuthorizedSnapshotEngine(ctx, hydrateSess, rootInfraTenantID, now)
	if err != nil {
		return graph.BlastRadiusReport{TargetIsStale: true}, err
	}
	report := eng.ComputeBlastRadius(originTenantID, originURIs, authMap, now)
	return graph.ForceStaleBlastRadiusReport(report), nil
}

func (s *Store) CorrelateFallbackRecentChanges(ctx context.Context, sess SessionContext, rootInfraTenantID, tenantID, originURI string, lookback time.Duration, maxHops int, now time.Time) ([]graph.CorrelatedChange, error) {
	eng, authMap, err := s.hydrateAuthorizedSnapshotEngine(ctx, sess, rootInfraTenantID, now)
	if err != nil {
		return nil, err
	}
	return eng.CorrelateRecentChanges(tenantID, originURI, authMap, lookback, maxHops, now), nil
}

func (s *Store) SubgraphForURIsFallback(ctx context.Context, sess SessionContext, rootInfraTenantID string, uris []string, now time.Time) ([]graph.NodeSnapshot, []graph.EdgeSnapshot, error) {
	eng, authMap, err := s.hydrateAuthorizedSnapshotEngine(ctx, sess, rootInfraTenantID, now)
	if err != nil {
		return nil, nil, err
	}
	nodes, edges := eng.SubgraphForURIs(authMap, uris)
	return nodes, edges, nil
}

func (s *Store) SubgraphFromRootFallback(ctx context.Context, sess SessionContext, rootInfraTenantID, tenantID, rootURI string, maxDepth int, now time.Time) ([]graph.NodeSnapshot, []graph.EdgeSnapshot, error) {
	eng, authMap, err := s.hydrateAuthorizedSnapshotEngine(ctx, sess, rootInfraTenantID, now)
	if err != nil {
		return nil, nil, err
	}
	nodes, edges := eng.SubgraphFromRoot(tenantID, rootURI, authMap, maxDepth)
	return nodes, edges, nil
}

func (s *Store) hydrateAuthorizedSnapshotEngine(ctx context.Context, sess SessionContext, rootInfraTenantID string, now time.Time) (*graph.Engine, map[string]bool, error) {
	eng := graph.NewEngine(rootInfraTenantID)
	authMap := make(map[string]bool, len(sess.AuthorizedTenantIDs))
	for _, tid := range sess.AuthorizedTenantIDs {
		authMap[tid] = true
	}

	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		aRows, aErr := tx.Query(ctx, `SELECT tenant_id::TEXT, alias_uri, canonical_sid_uri FROM public.graph_entity_aliases`)
		if aErr == nil {
			for aRows.Next() {
				var tid, alias, canon string
				if aRows.Scan(&tid, &alias, &canon) == nil {
					eng.UpsertAlias(tid, alias, canon)
				}
			}
			aRows.Close()
		}

		rows, err := tx.Query(ctx, `
			SELECT tenant_id::TEXT, sid_uri, is_edge, sid_layer::TEXT, subtype, require_client_prod_cosign, merged_state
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
				isEdge, reqCosign                   bool
				mergedRaw                           []byte
			)
			if err := rows.Scan(&tenantID, &sidURI, &isEdge, &layerStr, &subtype, &reqCosign, &mergedRaw); err != nil {
				return err
			}
			var merged storedGraphMergedState
			_ = json.Unmarshal(mergedRaw, &merged)
			if reqCosign {
				if merged.Attributes == nil {
					merged.Attributes = make(map[string]any)
				}
				merged.Attributes["require_client_prod_cosign"] = true
			}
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
				SourceConnector: firstNonEmptyStr(merged.HighestSource, "postgres-snapshot"),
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
