package postgres

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/internal/graph"
)

// An absent alias is an identity mapping. Query failures must propagate
// before callers lock a snapshot key or dispatch an external change.
func resolveAliasURITx(ctx context.Context, tx pgx.Tx, tenant, uri string) (string, error) {
	var result string
	err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT canonical_sid_uri FROM public.graph_entity_aliases
   WHERE tenant_id=$1 AND alias_uri=$2),$2)`, tenant, strings.TrimSpace(uri)).Scan(&result)
	return result, err
}

func (s *Store) ResolveAliases(ctx context.Context, sess SessionContext, tenant string, uris []string) ([]string, error) {
	var resolved []string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
   SELECT array_agg(COALESCE(a.canonical_sid_uri,btrim(i.uri)) ORDER BY i.idx)
   FROM unnest($2::text[]) WITH ORDINALITY AS i(uri,idx)
   LEFT JOIN public.graph_entity_aliases a ON a.alias_uri=btrim(i.uri) AND a.tenant_id=$1
  `, tenant, uris).Scan(&resolved)
	})
	return resolved, err
}

// Keep the mapping stable until every related snapshot has been updated.
func holdAliasesTx(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended('aliases:'||$1,0))", tenant)
	return err
}

func lockAliasesTx(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('aliases:'||$1,0))", tenant)
	return err
}

const aliasColumns = "alias_uri, canonical_sid_uri, source_connector, revision::text, updated_at"

func readAlias(row pgx.CollectableRow) (graph.Alias, error) {
	var a graph.Alias
	err := row.Scan(&a.URI, &a.CanonicalURI, &a.Source, &a.Revision, &a.UpdatedAt)
	return a, err
}

func (s *Store) SaveAliases(ctx context.Context, sess SessionContext, tenant string, edits []graph.Alias) error {
	normalized, err := graph.NormalizeAliases(edits)
	if err != nil {
		return err
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		// A concurrent create can introduce a chain even when each edit on its
		// own is valid. Lock the tenant's alias set before reading affected rows.
		if err := lockAliasesTx(ctx, tx, tenant); err != nil {
			return err
		}
		keys := make([]string, 0, len(edits)*2)
		for _, a := range normalized {
			keys = append(keys, a.URI, a.CanonicalURI)
		}
		rows, err := tx.Query(ctx, `SELECT `+aliasColumns+` FROM public.graph_entity_aliases
    WHERE tenant_id=$1 AND (alias_uri=ANY($2) OR canonical_sid_uri=ANY($2))`, tenant, keys)
		if err != nil {
			return err
		}
		existing, err := pgx.CollectRows(rows, readAlias)
		if err != nil {
			return err
		}
		current := make(map[string]graph.Alias, len(existing))
		for _, a := range existing {
			current[a.URI] = a
		}
		changes, err := graph.PlanAliases(current, normalized, time.Now().UTC())
		if err != nil {
			return err
		}
		for _, a := range changes {
			_, err := tx.Exec(ctx, `
    INSERT INTO public.graph_entity_aliases (tenant_id,alias_uri,canonical_sid_uri,source_connector,revision,updated_at)
      VALUES ($1,$2,$3,$4,$5,$6)
    ON CONFLICT (tenant_id,alias_uri) DO UPDATE SET canonical_sid_uri=EXCLUDED.canonical_sid_uri,
      source_connector=EXCLUDED.source_connector,revision=EXCLUDED.revision,updated_at=EXCLUDED.updated_at`,
				tenant, a.URI, a.CanonicalURI, a.Source, a.Revision, a.UpdatedAt)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) ListAliases(ctx context.Context, sess SessionContext, tenant, canonical string) ([]graph.Alias, error) {
	var out []graph.Alias
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+aliasColumns+` FROM public.graph_entity_aliases
    WHERE tenant_id=$1 AND ($2='' OR canonical_sid_uri=$2) ORDER BY alias_uri`, tenant, canonical)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, readAlias)
		return err
	})
	return out, err
}

func (s *Store) DeleteAlias(ctx context.Context, sess SessionContext, tenant, uri, revision string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockAliasesTx(ctx, tx, tenant); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public.graph_entity_aliases WHERE tenant_id=$1 AND alias_uri=$2 AND revision=$3`, tenant, uri, revision)
		if err == nil && tag.RowsAffected() != 1 {
			return graph.ErrStaleAlias
		}
		return err
	})
}
