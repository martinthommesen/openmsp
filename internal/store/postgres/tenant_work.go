package postgres

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

// Read only IDs, then claim work under the individual tenant session.
// Page and timer RLS policies require explicit authorized tenants even
// for projectors. Bound the session setting and query parameters per read.
func (s *Store) tenantsWithWork(ctx context.Context, provider, query string, args ...any) ([]string, error) {
	var tenants []string
	sess := SessionContext{ScopeMode: "system_projector", ProviderID: provider}
	opts := pgx.TxOptions{AccessMode: pgx.ReadOnly}
	err := s.WithTxOptions(ctx, sess, opts, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM public.tenants WHERE status='active' AND provider_id=$1`, provider)
		if err != nil {
			return err
		}
		tenants, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return nil, err
	}
	var due []string
	for group := range slices.Chunk(tenants, 256) {
		sess.AuthorizedTenantIDs = group
		if err := s.WithTxOptions(ctx, sess, opts, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, query, append([]any{group}, args...)...)
			if err != nil {
				return err
			}
			due, err = pgx.AppendRows(due, rows, pgx.RowTo[string])
			return err
		}); err != nil {
			return nil, err
		}
	}
	return due, nil
}
