package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
)

// The lock shares the command transaction with the batch insert. A paused,
// deleted or updated binding cannot race the version check.
func (s *Store) LockDiscoveryBinding(ctx context.Context, tenant, binding string) (*v1.ConnectorBinding, error) {
	cmd, ok := ctx.Value(commandKey{}).(*commandTx)
	if !ok || cmd.store != s {
		return nil, errors.New("discovery requires a command transaction")
	}
	var cb v1.ConnectorBinding
	var plane string
	err := cmd.tx.QueryRow(ctx, `SELECT id::text,tenant_id::text,connector_type,max_source_prio,execution_plane,COALESCE(edge_zone,''),enabled,version
        FROM public.connector_bindings WHERE tenant_id=$1 AND id=$2 FOR SHARE`, tenant, binding).
		Scan(&cb.Id, &cb.TenantId, &cb.ConnectorType, &cb.MaxSourcePrio, &plane, &cb.EdgeZone, &cb.Enabled, &cb.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cb.ExecutionPlane = FromSQLExecutionPlane(plane)
	return &cb, nil
}

func (s *Store) ListNodeAssertions(ctx context.Context, sess SessionContext, tenant, uri string, window graph.HistoryWindow) ([]graph.AppliedAssertion, int64, error) {
	var records []graph.AppliedAssertion
	var total int64
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		canonical, err := resolveAliasURITx(ctx, tx, tenant, uri)
		if err != nil {
			return err
		}
		if err := window.CheckSubject(canonical); err != nil {
			return err
		}
		if window.IncludeTotal {
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.graph_assertions WHERE tenant_id=$1 AND subject_uri=$2`, tenant, canonical).Scan(&total); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `
      SELECT assertion_id,assertion_kind,source_connector,source_priority,freshness_policy,ttl_seconds,attributes,
        valid_from,valid_to,recorded_at,COALESCE(source_binding_id::text,''),confidence::float8
      FROM public.graph_assertions
      WHERE tenant_id=$1 AND subject_uri=$2 AND assertion_id<$3
      ORDER BY assertion_id DESC LIMIT $4 OFFSET $5
    `, tenant, canonical, window.BeforeID, window.Limit, window.Offset)
		if err != nil {
			return err
		}
		records, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (graph.AppliedAssertion, error) {
			var r graph.AppliedAssertion
			r.TenantID, r.SubjectURI = tenant, canonical
			var attrs []byte
			if err := row.Scan(&r.ID, &r.Kind, &r.SourceConnector, &r.SourcePriority, &r.FreshnessPolicy, &r.TTLSeconds, &attrs, &r.ValidFrom, &r.ValidTo, &r.Now, &r.SourceBindingID, &r.Confidence); err != nil {
				return r, err
			}
			return r, json.Unmarshal(attrs, &r.Attributes)
		})
		return err
	})
	return records, total, err
}
