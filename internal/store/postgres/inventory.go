package postgres

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/internal/graph"
)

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
	items, _, err := inventoryTx(ctx, tx, []string{tenantID}, graph.NodeFilter{URI: uri, Page: graph.URIWindow{Limit: 1}})
	if err != nil || len(items) == 0 {
		return graph.NodeSnapshot{}, false, err
	}
	return items[0], true, nil
}

// Keep the optional count in the same transaction as its page. It
// represents all matches, even when the cursor has passed the last URI.
func (s *Store) ListGraphNodes(ctx context.Context, sess SessionContext, filter graph.NodeFilter) ([]graph.NodeSnapshot, int64, error) {
	var out []graph.NodeSnapshot
	var total int64
	err := s.WithTxOptions(ctx, sess, snapshotReadOptions(filter.Page.IncludeTotal), func(tx pgx.Tx) error {
		var err error
		out, total, err = inventoryTx(ctx, tx, sess.AuthorizedTenantIDs, filter)
		return err
	})
	return out, total, err
}

// Resolve an address once per tenant before looking up its snapshot. A
// correlated subquery would repeat that lookup for every node in the tenant.
func inventorySource(tenantIDs []string, filter graph.NodeFilter) (string, pgx.StrictNamedArgs) {
	args := pgx.StrictNamedArgs{}
	var from string
	switch {
	case filter.URI != "":
		args["tenants"], args["uri"] = tenantIDs, filter.URI
		from = ` FROM (SELECT DISTINCT unnest(@tenants::uuid[]) AS tenant_id) t
            LEFT JOIN public.graph_entity_aliases a
              ON a.tenant_id=t.tenant_id AND a.alias_uri=@uri
            JOIN public.graph_snapshots n
              ON n.tenant_id=t.tenant_id AND n.sid_uri=COALESCE(a.canonical_sid_uri,@uri)
            WHERE NOT n.is_edge`
	case len(tenantIDs) == 1:
		// ANY with a one-element array can force a sort of the whole tenant.
		args["tenant"] = tenantIDs[0]
		from = ` FROM public.graph_snapshots n WHERE n.tenant_id=@tenant::uuid AND NOT n.is_edge`
	default:
		args["tenants"] = tenantIDs
		from = ` FROM public.graph_snapshots n WHERE n.tenant_id=ANY(@tenants::uuid[]) AND NOT n.is_edge`
	}
	if filter.Layer != "" {
		from += ` AND n.sid_layer::text=@layer`
		args["layer"] = filter.Layer
	}
	if filter.Subtype != "" {
		from += ` AND n.subtype=@subtype`
		args["subtype"] = filter.Subtype
	}
	if filter.Name != "" {
		from += ` AND lower(coalesce(nullif(
            CASE WHEN jsonb_typeof(n.merged_state#>'{attributes,display_name}')='string'
                 THEN n.merged_state#>>'{attributes,display_name}' END,''),n.sid_uri))=lower(@name)`
		args["name"] = filter.Name
	}
	return from, args
}

func inventoryTx(ctx context.Context, tx pgx.Tx, tenantIDs []string, filter graph.NodeFilter) ([]graph.NodeSnapshot, int64, error) {
	from, args := inventorySource(tenantIDs, filter)
	var total int64
	if filter.Page.IncludeTotal {
		if err := tx.QueryRow(ctx, "SELECT count(*) "+from, args).Scan(&total); err != nil {
			return nil, 0, err
		}
	}
	if filter.Page.After != "" {
		from += ` AND n.sid_uri COLLATE "C" > @after`
		args["after"] = filter.Page.After
	}
	args["limit"], args["offset"] = filter.Page.Limit, filter.Page.Offset
	rows, err := tx.Query(ctx, `
        SELECT n.tenant_id::text, n.sid_uri,n.sid_layer::text,n.subtype,n.require_client_prod_cosign,n.merged_state,n.active_sources
        `+from+`
         ORDER BY n.sid_uri COLLATE "C",n.tenant_id
         LIMIT NULLIF(@limit::bigint,0) OFFSET @offset
    `, args)
	if err != nil {
		return nil, 0, err
	}
	nodes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (graph.NodeSnapshot, error) {
		var tenant, uri, layer, subtype string
		var cosign bool
		var merged, sources []byte
		if err := row.Scan(&tenant, &uri, &layer, &subtype, &cosign, &merged, &sources); err != nil {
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
		return a.Node(active), nil
	})
	return nodes, total, err
}

func (s *Store) ListAliases(ctx context.Context, sess SessionContext, tenant, canonical string, w graph.URIWindow) ([]graph.Alias, int64, error) {
	const from = ` FROM public.graph_entity_aliases WHERE tenant_id=$1 AND ($2='' OR canonical_sid_uri=$2)`
	var out []graph.Alias
	var total int64
	err := s.WithTxOptions(ctx, sess, snapshotReadOptions(w.IncludeTotal), func(tx pgx.Tx) error {
		if w.IncludeTotal {
			if err := tx.QueryRow(ctx, "SELECT count(*) "+from, tenant, canonical).Scan(&total); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT `+aliasColumns+from+`
          AND alias_uri COLLATE "C" > $3
          ORDER BY alias_uri COLLATE "C"
          LIMIT NULLIF($4::bigint,0) OFFSET $5`, tenant, canonical, w.After, w.Limit, w.Offset)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, readAlias)
		return err
	})
	return out, total, err
}
