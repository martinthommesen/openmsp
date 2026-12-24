package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/internal/graph"
)

// Lock the binding before reading its current contributions. Discovery
// takes a shared lock, so no last heartbeat can escape withdrawal.
func (s *Store) DeleteConnectorBinding(ctx context.Context, sess SessionContext, tenant, binding string, expected int64) ([]graph.AppliedAssertion, error) {
	var records []graph.AppliedAssertion
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		origin := graph.Assertion{TenantID: tenant, Confidence: 1}
		err := tx.QueryRow(ctx, `SELECT id::text,connector_type,max_source_prio
			FROM public.connector_bindings WHERE tenant_id=$1 AND id=$2 AND version=$3 FOR UPDATE`,
			tenant, binding, expected).Scan(&origin.SourceBindingID, &origin.SourceConnector, &origin.SourcePriority)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVersionConflict
		}
		if err != nil {
			return err
		}
		origin.Now = time.Now().UTC()

		// Use the keys in inventory, regardless of any newer alias mappings.
		rows, err := tx.Query(ctx, `SELECT sid_uri, sid_layer::text, is_edge,
		    active_sources->$2::text->>'subtype', COALESCE(merged_state->>'predicate',''),
		    COALESCE(merged_state->>'object_tenant_id',''), COALESCE(merged_state->>'object_layer',''),
		    COALESCE(merged_state->>'object_uri','')
			FROM public.graph_snapshots
			WHERE tenant_id=$1 AND active_sources ? $2::text
			ORDER BY is_edge DESC, entity_key_sha256`, tenant, origin.SourceBindingID)
		if err != nil {
			return err
		}
		withdrawals, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (graph.AppliedAssertion, error) {
			r := graph.AppliedAssertion{Assertion: origin}
			var edge bool
			if err := row.Scan(&r.SubjectURI, &r.SubjectLayer, &edge, &r.SubjectSubtype, &r.Predicate, &r.ObjectTenantID, &r.ObjectLayer, &r.ObjectURI); err != nil {
				return r, err
			}
			r.Kind = "node_retire"
			if edge {
				r.Kind = "edge_retire"
			}
			err := r.Prepare()
			return r, err
		})
		if err != nil {
			return err
		}
		records, err = applyCanonicalBatchTx(ctx, tx, withdrawals)
		if err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `DELETE FROM public.connector_bindings WHERE tenant_id=$1 AND id=$2 AND version=$3`, tenant, binding, expected)
		if err == nil && result.RowsAffected() != 1 {
			return ErrVersionConflict
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return records, nil
}
